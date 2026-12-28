package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"gopkg.in/yaml.v3"
)

const version = "0.6.0"

//go:embed index.html
var page []byte

type Config struct {
	Remote    RemoteConfig      `yaml:"remote_resolution"`
	WSS       WSS               `yaml:"wss"`
	Strategy  string            `yaml:"strategy"`
	Emergency Emergency         `yaml:"emergency"`
	Bootstrap Bootstrap         `yaml:"bootstrap"`
	Data      string            `yaml:"data"`
	Mode      string            `yaml:"mode"`
	DoH       string            `yaml:"doh"`
	DNS       string            `yaml:"dns"`
	UI        string            `yaml:"ui"`
	Relay     bool              `yaml:"relay"`
	Peers     []string          `yaml:"peers"`
	Listen    []string          `yaml:"listen"`
	Catalog   []string          `yaml:"catalog"`
	LAN       []string          `yaml:"lan"`
	ACL       []string          `yaml:"acl"`
	Forward   map[string]string `yaml:"forward"`
	Upstreams []string          `yaml:"upstreams"`
	Types     []string          `yaml:"types"`
	Sharing   string            `yaml:"sharing"`
	MinHits   int               `yaml:"min_hits"`
	Exclude   []string          `yaml:"exclude"`
	Trust     Trust             `yaml:"trust"`
	Resources Resources         `yaml:"resources"`
	networks  []netip.Prefix
	lab       bool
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
	override(&c)
	err = c.validate()
	return c, err
}

func (m *mesh) dashboard() http.Handler {
	mux := http.NewServeMux()
	reg := prometheus.NewRegistry()
	r := m.resolver
	reg.MustRegister(r.requests, r.hits, r.invalid, r.imports, r.stats.latency, r.stats.sources, r.stats.rejects)
	m.metrics(reg)
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET /v1/cache", r.inspectHandler)
	mux.HandleFunc("GET /v1/diagnostics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(diagnostics(m.status()))
	})
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m.status())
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
	debug.SetMemoryLimit(c.Resources.ram)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	if e = os.MkdirAll(c.Data, 0700); e != nil {
		return e
	}
	cache := pebble.NewCache(c.Resources.ram / 32)
	defer cache.Unref()
	db, e := pebble.Open(filepath.Join(c.Data, "catalog"), &pebble.Options{MaxOpenFiles: 64, Cache: cache, MemTableSize: 2 << 20})
	if e != nil {
		return e
	}
	defer db.Close()
	r := newResolver(db, c, anchors)
	m, e := startMesh(ctx, c, r)
	if e != nil {
		return e
	}
	defer r.stats.save(db)
	defer m.close()
	m.run(func() { r.control(m.ctx) })
	errs := make(chan error, 3+2*len(c.LAN))
	for _, addr := range append([]string{c.DNS}, c.LAN...) {
		for _, proto := range []string{"udp", "tcp"} {
			server := &dns.Server{Addr: addr, Net: proto, Handler: r, UDPSize: 4096, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second}
			go func() { errs <- server.ListenAndServe() }()
			defer server.Shutdown()
		}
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
	action := run
	if len(os.Args) > 1 {
		action = cli
	}
	if e := action(); e != nil {
		slog.Error("startup", "error", e)
		os.Exit(1)
	}
}
