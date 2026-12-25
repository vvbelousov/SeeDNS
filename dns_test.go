package main

import (
	"context"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/miekg/dns"
)

func TestPrivateCache(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, e := io.ReadAll(r.Body)
		if e != nil {
			t.Error(e)
			return
		}
		q := new(dns.Msg)
		if e = q.Unpack(b); e != nil {
			t.Error(e)
			return
		}
		m := new(dns.Msg).SetReply(q)
		m.AuthenticatedData = true
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.43")}}
		b, e = m.Pack()
		if e != nil {
			t.Error(e)
			return
		}
		_, _ = w.Write(b)
	}))
	defer upstream.Close()
	sender, local := labCatalog(t, anchors, "tcp/0", []string{"example.test."}, upstream.URL)
	for _, network := range []string{"udp", "tcp"} {
		var addr string
		ready := make(chan struct{})
		s := &dns.Server{Handler: local, NotifyStartedFunc: func() { close(ready) }}
		if network == "udp" {
			l, e := net.ListenPacket(network, "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			s.PacketConn = l
			addr = l.LocalAddr().String()
		} else {
			l, e := net.Listen(network, "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			s.Listener = l
			addr = l.Addr().String()
		}
		go func() { _ = s.ActivateAndServe() }()
		select {
		case <-ready:
		case <-time.After(3 * time.Second):
			t.Fatal("DNS listener unavailable")
		}
		q := new(dns.Msg).SetQuestion("not-in-catalog.test.", dns.TypeA)
		q.AuthenticatedData = true
		m, _, e := (&dns.Client{Net: network}).Exchange(q, addr)
		_ = s.Shutdown()
		if e != nil || m.Id != q.Id || m.AuthenticatedData || len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "192.0.2.43" {
			t.Fatalf("bad %s response: %v %v", network, m, e)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("DoH requests: %d", calls.Load())
	}
	receiver, empty := labNode(t, anchors, "tcp/0")
	if err := receiver.pull(context.Background(), peer.AddrInfo{ID: sender.h.ID(), Addrs: sender.h.Addrs()}); err != nil {
		t.Fatal(err)
	}
	if empty.importsValue() != 0 {
		t.Fatal("private cache was shared")
	}
}

func TestPublicLookupOptIn(t *testing.T) {
	if !*external {
		t.Skip("use -live to test the default DoH endpoint")
	}
	c, err := config()
	if err != nil {
		t.Fatal(err)
	}
	sender, live := labCatalog(t, anchors, "tcp/0", c.Catalog, c.DoH)
	receiver, offline := labCatalog(t, anchors, "tcp/0", c.Catalog, "off")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if !live.warm(ctx) {
		t.Fatal("no validated live records")
	}
	if e := receiver.pull(ctx, peer.AddrInfo{ID: sender.h.ID(), Addrs: sender.h.Addrs()}); e != nil {
		t.Fatal(e)
	}
	if e := receiver.h.Network().ClosePeer(sender.h.ID()); e != nil {
		t.Fatal(e)
	}
	checked := 0
	for _, n := range c.Catalog {
		for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
			q := new(dns.Msg).SetQuestion(n, typ)
			q.SetEdns0(1232, true)
			if a := offline.answer(ctx, q); a.AuthenticatedData && a.Rcode == 0 && len(a.Answer) > 1 {
				checked++
			}
		}
	}
	t.Logf("verified at source %d, imported %d, answered offline %d", live.importsValue(), offline.importCount.Load(), checked)
	if checked == 0 {
		t.Fatal("no offline responses")
	}
}

var external = flag.Bool("live", false, "use real DoH for the public catalog")
