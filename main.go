package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"gopkg.in/yaml.v3"
)

const version = "0.1.0-alpha.1"

//go:embed index.html
var page []byte

type Config struct {
	Data    string   `yaml:"data"`
	Mode    string   `yaml:"mode"`
	DoH     string   `yaml:"doh"`
	DNS     string   `yaml:"dns"`
	UI      string   `yaml:"ui"`
	Relay   bool     `yaml:"relay"`
	Peers   []string `yaml:"peers"`
	Listen  []string `yaml:"listen"`
	Catalog []string `yaml:"catalog"`
	lab     bool
}

func config() (Config, error) {
	c := Config{Data: "data", Mode: "public", DoH: "https://cloudflare-dns.com/dns-query", DNS: "127.0.0.1:53053", UI: "127.0.0.1:53057", Listen: []string{"/ip4/0.0.0.0/udp/53054/quic-v1", "/ip4/0.0.0.0/tcp/53054"}, Catalog: []string{"cloudflare.com.", "ietf.org.", "nic.cz.", "ripe.net.", "isc.org."}}
	path := os.Getenv("SEEDNS_CONFIG")
	optional := path == ""
	if optional {
		path = "seedns.yaml"
	}
	file, err := os.Open(path)
	if err == nil {
		defer file.Close()
		dec := yaml.NewDecoder(file)
		dec.KnownFields(true)
		if err = dec.Decode(&c); err != nil {
			return c, err
		}
	} else if !optional || !os.IsNotExist(err) {
		return c, err
	}
	for k, v := range map[string]*string{"DATA": &c.Data, "MODE": &c.Mode, "DNS": &c.DNS, "UI": &c.UI, "DOH": &c.DoH} {
		if val, ok := os.LookupEnv("SEEDNS_" + k); ok {
			*v = val
		}
	}
	if s, ok := os.LookupEnv("SEEDNS_PEERS"); ok {
		c.Peers = strings.Fields(strings.ReplaceAll(s, ",", " "))
	}
	if c.Mode != "public" && c.Mode != "private" {
		return c, fmt.Errorf("mode must be public or private")
	}
	if len(c.Listen) == 0 || len(c.Peers) > 8 || len(c.Catalog) > 16 || c.Data == "" {
		return c, fmt.Errorf("invalid configuration size")
	}
	for _, addr := range []string{c.UI, c.DNS} {
		host, _, e := net.SplitHostPort(addr)
		if e != nil || !net.ParseIP(host).IsLoopback() {
			return c, fmt.Errorf("loopback listeners only: %s", addr)
		}
	}
	if u, e := url.Parse(c.DoH); c.DoH != "off" && (e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil) {
		return c, fmt.Errorf("doh must be HTTPS or off")
	}
	for i, n := range c.Catalog {
		n = strings.ToLower(dns.Fqdn(n))
		l, valid := dns.IsDomainName(n)
		if !valid || l < 2 || l > 5 || strings.ContainsAny(n, "/*\\") {
			return c, fmt.Errorf("invalid catalog domain %q", n)
		}
		c.Catalog[i] = n
	}
	return c, nil
}

func (m *mesh) dashboard() http.Handler {
	mux := http.NewServeMux()
	reg := prometheus.NewRegistry()
	r := m.resolver
	reg.MustRegister(r.requests, r.hits, r.invalid, r.imports)
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, _ *http.Request) {
		m.lock.Lock()
		last := m.lastPull
		known := len(m.known)
		m.lock.Unlock()
		count := 0
		r.mu.RLock()
		for _, e := range r.shared {
			if e.until > time.Now().Unix() {
				count++
			}
		}
		r.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"version": version, "imports": r.importCount.Load(), "mode": m.config.Mode, "id": m.h.ID().String(), "addresses": m.addresses(), "routing": m.router.RoutingTable().Size(), "neighbors": known, "topicPeers": len(m.topic.ListPeers()), "lastSnapshot": last, "verified": count, "catalog": len(r.allowed), "dns": m.config.DNS})
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(page)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		host := q.Host
		if h, _, e := net.SplitHostPort(host); e == nil {
			host = h
		}
		if host != "localhost" && !net.ParseIP(host).IsLoopback() {
			http.Error(w, "Forbidden", 403)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, q)
	})
}

func run() error {
	c, e := config()
	if e != nil {
		return e
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	if e = os.MkdirAll(c.Data, 0700); e != nil {
		return e
	}
	db, e := pebble.Open(filepath.Join(c.Data, "catalog"), &pebble.Options{MaxOpenFiles: 64})
	if e != nil {
		return e
	}
	defer db.Close()
	r := newResolver(db, c, anchors)
	m, e := startMesh(ctx, c, r)
	if e != nil {
		return e
	}
	defer m.close()
	errs := make(chan error, 3)
	for _, proto := range []string{"udp", "tcp"} {
		server := &dns.Server{Addr: c.DNS, Net: proto, Handler: r, UDPSize: 4096, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second}
		go func() { errs <- server.ListenAndServe() }()
		defer server.Shutdown()
	}
	admin := &http.Server{Addr: c.UI, Handler: m.dashboard(), ReadHeaderTimeout: 4 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 30 * time.Second}
	go func() { errs <- admin.ListenAndServe() }()
	defer admin.Close()
	slog.Info("SeeDNS", "version", version, "mode", c.Mode, "dns", c.DNS, "ui", c.UI, "peer", m.h.ID(), "addresses", m.addresses())
	select {
	case <-ctx.Done():
		return nil
	case e = <-errs:
		return e
	}
}
func main() {
	if e := run(); e != nil {
		slog.Error("startup", "error", e)
		os.Exit(1)
	}
}
