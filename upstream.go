package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type upstream struct {
	raw    string
	mu     sync.Mutex
	info   endpointInfo
	retry  time.Time
	streak int
	idle   []*dns.Conn
}
type endpointInfo struct {
	DownSince time.Time `json:"downSince,omitzero"`
	Address   string    `json:"address"`
	State     string    `json:"state"`
	Latency   float64   `json:"latencyMs"`
	Success   uint64    `json:"success"`
	Failures  uint64    `json:"failures"`
	Last      time.Time `json:"last"`
}

func (u *upstream) status() endpointInfo { u.mu.Lock(); defer u.mu.Unlock(); return u.info }
func (u *upstream) exchange(ctx context.Context, q *dns.Msg, budget time.Duration) ([]byte, error) {
	start := time.Now()
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	raw, err := u.send(ctx, u.raw, q)
	if err != nil && parent.Err() == context.Canceled {
		return nil, err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.info.Last = time.Now()
	if err == invalid {
		// A malformed reply is a policy failure, not evidence of an outage.
		u.info.Failures++
		u.info.State = "degraded"
		u.info.DownSince = time.Time{}
		u.retry = time.Time{}
		u.streak = 0
		return nil, invalid
	}
	if err != nil {
		u.info.Failures++
		u.streak++
		u.info.State = "degraded"
		if u.streak >= 3 {
			u.info.State = "down"
			if u.info.DownSince.IsZero() {
				u.info.DownSince = time.Now()
			}
			u.retry = time.Now().Add(20 * time.Second)
		}
	} else {
		u.streak = 0
		u.info.DownSince = time.Time{}
		ms := float64(time.Since(start).Microseconds()) / 1000
		if u.info.Success > 0 {
			ms = u.info.Latency*.75 + ms*.25
		}
		u.info.State = "up"
		u.info.Latency = ms
		u.info.Success++
		u.retry = time.Time{}
	}
	if err == nil {
		var reply dns.Msg
		if reply.Unpack(raw) != nil || (reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError) {
			return nil, invalid
		}
	}
	return raw, err
}
func exchange(ctx context.Context, addr string, q *dns.Msg) ([]byte, error) {
	return (*upstream)(nil).send(ctx, addr, q)
}
func (u *upstream) send(ctx context.Context, addr string, q *dns.Msg) ([]byte, error) {
	var raw []byte
	var m dns.Msg
	if strings.HasPrefix(addr, "http") {
		wire, e := q.Pack()
		if e != nil {
			return nil, e
		}
		req, e := http.NewRequestWithContext(ctx, "POST", addr, bytes.NewReader(wire))
		if e != nil {
			return nil, e
		}
		req.Header.Set("Accept", "application/dns-message")
		req.Header.Set("Content-Type", "application/dns-message")
		res, e := httpClient.Do(req)
		if e != nil {
			return nil, e
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("DoH HTTP %d", res.StatusCode)
		}
		raw, e = io.ReadAll(io.LimitReader(res.Body, 65536))
		if e != nil || len(raw) > 65535 || m.Unpack(raw) != nil {
			return nil, invalid
		}
	} else {
		client := dns.Client{Net: "udp", Timeout: 2 * time.Second}
		wire := q.Copy()
		wire.Id = dns.Id()
		if strings.HasPrefix(addr, "tls://") {
			u, e := url.Parse(addr)
			if e != nil {
				return nil, e
			}
			port := u.Port()
			if port == "" {
				port = "853"
			}
			addr = net.JoinHostPort(u.Hostname(), port)
			client.Net = "tcp-tls"
			client.Timeout = 6 * time.Second
			client.TLSConfig = &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
		}
		var a *dns.Msg
		var err error
		if client.Net == "tcp-tls" && u != nil {
			a, err = u.dot(ctx, &client, wire, addr)
		} else {
			a, _, err = client.ExchangeContext(ctx, wire, addr)
		}
		if err == nil && a.Truncated && client.Net == "udp" {
			client.Net = "tcp"
			a, _, err = client.ExchangeContext(ctx, wire, addr)
		}
		if err != nil {
			return nil, err
		}
		if a.Id != wire.Id {
			return nil, invalid
		}
		m = *a
		m.Id = q.Id
		raw, err = m.Pack()
		if err != nil {
			return nil, err
		}
	}
	if !m.Response || m.Truncated || m.Opcode != dns.OpcodeQuery || m.Id != q.Id || len(m.Question) != 1 || m.Question[0] != q.Question[0] {
		return nil, invalid
	}
	return raw, nil
}
func question(n string, t uint16, do bool) *dns.Msg {
	q := new(dns.Msg).SetQuestion(n, t)
	q.Id = 0
	if do {
		q.SetEdns0(1232, true)
	}
	return q
}
func (r *resolver) query(ctx context.Context, n string, t uint16, do bool) ([]byte, error) {
	q := question(n, t, do)
	if addr := r.cfg.local(n); addr != "" {
		return exchange(ctx, addr, q)
	}
	if special(n) && t != dns.TypeDS && t != dns.TypeDNSKEY {
		return nil, invalid
	}
	type candidate struct {
		u     *upstream
		score float64
	}
	var list []candidate
	for _, u := range r.pool {
		u.mu.Lock()
		score := u.info.Latency
		if !u.retry.IsZero() {
			if time.Now().Before(u.retry) {
				u.mu.Unlock()
				continue
			}
			score += 100000
		} else if u.streak > 0 {
			score += 10000
		}
		u.mu.Unlock()
		list = append(list, candidate{u, score})
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].score < list[j].score })
	denied := false
	for _, c := range list {
		if ctx.Err() != nil {
			break
		}
		// Keep the full cold TLS handshake budget for a single endpoint.
		// Leave time for failover when an alternative is configured.
		budget := 6 * time.Second
		if len(list) > 1 {
			budget = 2400 * time.Millisecond
		}
		if !c.u.reserve() {
			continue
		}
		if raw, e := c.u.exchange(ctx, q, budget); e == nil {
			return raw, nil
		} else if e == invalid {
			denied = true
		}
	}
	if denied {
		return nil, invalid
	}
	return nil, fmt.Errorf("no available upstream")
}
func (r *resolver) probe(ctx context.Context) {
	for ctx.Err() == nil {
		var wg sync.WaitGroup
		for _, u := range r.pool {
			if u.reserve() {
				wg.Go(func() { _, _ = u.exchange(ctx, question(".", dns.TypeNS, false), 6*time.Second) })
			}
		}
		wg.Wait()
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}
func safeRecords(records []dns.RR) bool {
	ok := func(ip net.IP) bool { a, yes := netip.AddrFromSlice(ip); return yes && publicIP(a) }
	for _, rr := range records {
		var params []dns.SVCBKeyValue
		switch v := rr.(type) {
		case *dns.A:
			if !ok(v.A) {
				return false
			}
		case *dns.AAAA:
			if !ok(v.AAAA) {
				return false
			}
		case *dns.HTTPS:
			params = v.Value
		case *dns.SVCB:
			params = v.Value
		case *dns.CNAME:
			if special(strings.ToLower(v.Target)) {
				return false
			}
		}
		for _, p := range params {
			var hints []net.IP
			switch a := p.(type) {
			case *dns.SVCBIPv4Hint:
				hints = a.Hint
			case *dns.SVCBIPv6Hint:
				hints = a.Hint
			}
			for _, ip := range hints {
				if !ok(ip) {
					return false
				}
			}
		}
	}
	return true
}

// Allow a single retry after the breaker cooldown, including health checks.
func (u *upstream) reserve() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.retry.IsZero() {
		return true
	}
	if time.Now().Before(u.retry) {
		return false
	}
	u.retry = time.Now().Add(20 * time.Second)
	return true
}

func (u *upstream) closeIdle() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, c := range u.idle {
		_ = c.Close()
	}
	u.idle = nil
}

// A connection has one owner at a time. Retry once on a closed idle socket.
func (u *upstream) dot(ctx context.Context, client *dns.Client, q *dns.Msg, addr string) (*dns.Msg, error) {
	u.mu.Lock()
	var c *dns.Conn
	if n := len(u.idle); n > 0 {
		c = u.idle[n-1]
		u.idle = u.idle[:n-1]
	}
	u.mu.Unlock()
	for {
		reused := c != nil
		var err error
		if !reused {
			c, err = client.DialContext(ctx, addr)
			if err != nil {
				return nil, err
			}
		}
		a, _, err := client.ExchangeWithConnContext(ctx, q, c)
		if err == nil && a != nil && a.Id == q.Id && a.Response && len(a.Question) == 1 && a.Question[0] == q.Question[0] {
			u.mu.Lock()
			if len(u.idle) < 2 {
				u.idle = append(u.idle, c)
			} else {
				_ = c.Close()
			}
			u.mu.Unlock()
			return a, nil
		}
		_ = c.Close()
		if err == nil {
			return nil, invalid
		}
		if !reused || ctx.Err() != nil {
			return nil, err
		}
		c = nil
	}
}
