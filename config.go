package main

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/miekg/dns"
)

type Resources struct {
	Profile             string `yaml:"profile" json:"profile"`
	Memory              string `yaml:"max_memory" json:"max_memory"`
	Storage             string `yaml:"max_storage" json:"max_storage"`
	Peers               int    `yaml:"max_peers" json:"max_peers"`
	Upload              string `yaml:"max_upload" json:"max_upload"`
	Download            string `yaml:"max_download" json:"max_download"`
	ram, disk, up, down int64
}

func size(s string, rate bool) (int64, error) {
	units := map[string]int64{"MiB": 1 << 20, "GiB": 1 << 30}
	if rate {
		units = map[string]int64{"Kbps": 125, "Mbps": 125000, "Gbps": 125000000}
	}
	for suffix, scale := range units {
		if n, err := strconv.ParseInt(strings.TrimSuffix(s, suffix), 10, 32); strings.HasSuffix(s, suffix) && err == nil && n > 0 && n <= 100000 {
			return n * scale, nil
		}
	}
	return 0, fmt.Errorf("invalid resource value %q", s)
}
func (r *Resources) defaults() error {
	r.Profile = strings.ToLower(r.Profile)
	if r.Profile == "" {
		r.Profile = "home"
	}
	type limits struct {
		ram, disk, up, down string
		peers               int
	}
	p, ok := map[string]limits{"lite": {"128MiB", "256MiB", "1Mbps", "5Mbps", 16}, "home": {"256MiB", "2GiB", "5Mbps", "20Mbps", 64}, "full": {"1GiB", "20GiB", "20Mbps", "100Mbps", 256}, "infrastructure": {"2GiB", "40GiB", "100Mbps", "500Mbps", 512}}[r.Profile]
	if !ok {
		return fmt.Errorf("unknown resource profile")
	}
	if r.Peers == 0 {
		r.Peers = p.peers
	}
	if r.Peers < 1 || r.Peers > 4096 {
		return fmt.Errorf("max_peers must be 1..4096")
	}
	for _, v := range []struct {
		dst  *string
		def  string
		n    *int64
		rate bool
	}{{&r.Memory, p.ram, &r.ram, false}, {&r.Storage, p.disk, &r.disk, false}, {&r.Upload, p.up, &r.up, true}, {&r.Download, p.down, &r.down, true}} {
		if *v.dst == "" {
			*v.dst = v.def
		}
		n, e := size(*v.dst, v.rate)
		if e != nil {
			return e
		}
		*v.n = n
	}
	if r.ram < 96<<20 || r.disk < 32<<20 || r.up < 125000 || r.down < 125000 {
		return fmt.Errorf("minimum 96MiB RAM, 32MiB storage, 1Mbps per direction")
	}
	return nil
}

type Region struct {
	Name       string   `yaml:"name"`
	Publishers []string `yaml:"publishers"`
}

func (t Trust) allPublishers() []string {
	ids := append([]string(nil), t.Publishers...)
	for _, g := range t.Regions {
		ids = append(ids, g.Publishers...)
	}
	return ids
}

type Trust struct {
	Regions         []Region `yaml:"regions"`
	Dynamic         bool     `yaml:"dynamic"`
	PublishUnsigned bool     `yaml:"publish_unsigned"`
	Publishers      []string `yaml:"publishers"`
	Threshold       int      `yaml:"threshold"`
	Domains         []string `yaml:"domains"`
}

var portable = map[uint16]bool{dns.TypeA: true, dns.TypeAAAA: true, dns.TypeMX: true, dns.TypeTXT: true, dns.TypeNS: true, dns.TypeSRV: true, dns.TypeCNAME: true, dns.TypeHTTPS: true, dns.TypeSVCB: true, dns.TypeDS: true, dns.TypeDNSKEY: true}

func (c Config) types() []uint16 {
	if len(c.Types) == 0 {
		return []uint16{dns.TypeA, dns.TypeAAAA}
	}
	var out []uint16
	for _, s := range c.Types {
		out = append(out, dns.StringToType[strings.ToUpper(s)])
	}
	return out
}
func (c Config) endpoints() []string {
	if c.DoH == "off" {
		return nil
	}
	if len(c.Upstreams) > 0 {
		return c.Upstreams
	}
	if c.DoH == "" {
		return nil
	}
	return []string{c.DoH}
}
func domain(n string) (string, error) {
	n = strings.ToLower(dns.Fqdn(n))
	if _, ok := dns.IsDomainName(n); !ok || n == "." || strings.Trim(n, "abcdefghijklmnopqrstuvwxyz0123456789-_.") != "" {
		return "", fmt.Errorf("invalid domain %q", n)
	}
	return n, nil
}
func (c Config) local(n string) string {
	var zone, addr string
	for z, target := range c.Forward {
		if dns.IsSubDomain(z, n) && len(z) > len(zone) {
			zone, addr = z, target
		}
	}
	return addr
}
func special(n string) bool {
	if dns.CountLabel(n) == 1 {
		return true
	}
	for _, z := range []string{"localhost.", "local.", "home.arpa.", "internal.", "lan.", "invalid.", "onion.", "10.in-addr.arpa.", "168.192.in-addr.arpa.", "127.in-addr.arpa.", "d.f.ip6.arpa.", "c.f.ip6.arpa."} {
		if dns.IsSubDomain(z, n) {
			return true
		}
	}
	if strings.HasSuffix(n, ".172.in-addr.arpa.") {
		parts := dns.SplitDomainName(n)
		if len(parts) >= 4 {
			v, _ := strconv.Atoi(parts[len(parts)-4])
			return v >= 16 && v <= 31
		}
	}
	return false
}
func (c *Config) validate() error {
	if err := c.policyDefaults(); err != nil {
		return err
	}
	if err := c.bootstrapCheck(); err != nil {
		return err
	}
	if err := c.Resources.defaults(); err != nil {
		return err
	}
	if c.Mode != "public" && c.Mode != "private" || len(c.Listen) == 0 || len(c.Peers) > c.Resources.Peers || c.Data == "" {
		return fmt.Errorf("invalid mode, listeners, peer count or data directory")
	}
	for _, s := range c.ACL {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().IsPrivate() || !p.Masked().Addr().IsPrivate() || p.Addr().Is4In6() {
			return fmt.Errorf("acl requires private CIDR")
		}
		valid := false
		for _, v := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"} {
			q := netip.MustParsePrefix(v)
			if q.Contains(p.Addr()) && p.Bits() >= q.Bits() {
				valid = true
			}
		}
		if !valid {
			return fmt.Errorf("acl outside private range")
		}
		c.networks = append(c.networks, p.Masked())
	}
	for _, s := range append([]string{c.UI, c.DNS}, c.LAN...) {
		a, e := netip.ParseAddrPort(s)
		if e != nil || a.Port() == 0 || (!a.Addr().IsLoopback() && (s == c.UI || !a.Addr().IsPrivate() || len(c.networks) == 0)) {
			return fmt.Errorf("invalid listener %q: UI requires loopback, LAN needs a private address and acl", s)
		}
	}
	if len(c.endpoints()) > 8 {
		return fmt.Errorf("at most 8 upstreams")
	}
	for _, s := range c.endpoints() {
		u, e := url.Parse(s)
		if e != nil || u.Hostname() == "" || !strings.HasPrefix(s, u.Scheme+"://") || u.User != nil || u.Fragment != "" || !(u.Scheme == "https" || u.Scheme == "tls" && u.Path == "" && u.RawQuery == "") {
			return fmt.Errorf("upstreams require https:// or tls://")
		}
	}
	if err := c.sharingDefaults(); err != nil {
		return err
	}
	f := map[string]string{}
	for z, addr := range c.Forward {
		n, e := domain(z)
		a, err := netip.ParseAddrPort(addr)
		if e != nil || err != nil || a.Port() == 0 || !a.Addr().IsPrivate() && !a.Addr().IsLoopback() || f[n] != "" || addr == c.DNS {
			return fmt.Errorf("invalid or duplicate local forward %q", z)
		}
		for _, s := range c.LAN {
			if addr == s {
				return fmt.Errorf("forward loop")
			}
		}
		f[n] = addr
	}
	c.Forward = f
	if err := c.remoteDefaults(); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, names := range [][]string{c.Catalog, c.Trust.Domains} {
		for i, n := range names {
			name, e := domain(n)
			if e != nil || special(name) || c.local(name) != "" || c.excluded(name) || seen[name] {
				return fmt.Errorf("invalid, duplicate or private catalog name %q", n)
			}
			seen[name] = true
			names[i] = name
		}
	}
	types := map[uint16]bool{}
	for _, t := range c.types() {
		if !portable[t] || types[t] {
			return fmt.Errorf("unsupported or duplicate catalog type")
		}
		types[t] = true
	}
	if len(c.types())*len(c.Catalog)+2*len(c.Trust.Domains) > int(c.Resources.ram>>15) {
		return fmt.Errorf("catalog exceeds profile budget")
	}
	ids := map[peer.ID]bool{}
	regions := map[string]bool{}
	for _, g := range c.Trust.Regions {
		if !c.Trust.Dynamic || len(c.Trust.Publishers) > 0 || strings.TrimSpace(g.Name) == "" || regions[g.Name] || len(g.Publishers) < c.Trust.Threshold {
			return fmt.Errorf("trust.regions requires dynamic mode, distinct names and a quorum per region, without top-level publishers")
		}
		regions[g.Name] = true
	}
	for _, s := range c.Trust.allPublishers() {
		id, e := peer.Decode(s)
		if e != nil || ids[id] {
			return fmt.Errorf("invalid or duplicate publisher")
		}
		ids[id] = true
	}
	if len(ids) == 0 && c.Trust.Threshold != 0 || len(ids) > 16 || len(ids) > 0 && (c.Trust.Threshold < 1 || c.Trust.Threshold > len(ids) || len(c.Trust.Domains) == 0 && !c.Trust.Dynamic) {
		return fmt.Errorf("trust needs domains, 1..16 distinct publishers and explicit threshold")
	}
	if c.Trust.Dynamic && c.Trust.Threshold < 2 {
		return fmt.Errorf("trust.dynamic requires at least two distinct pinned publishers and threshold >= 2")
	}
	if c.Trust.PublishUnsigned && c.Sharing != "popular" {
		return fmt.Errorf("trust.publish_unsigned requires sharing: popular")
	}
	if c.Trust.Dynamic && c.Sharing == "off" {
		return fmt.Errorf("trust.dynamic requires dynamic exchange")
	}
	return nil
}
func (c Config) allow(addr net.Addr) bool {
	host, _, e := net.SplitHostPort(addr.String())
	if e != nil {
		return false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	for _, p := range c.networks {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
func override(c *Config) {
	if s := os.Getenv("SEEDNS_SHARING"); s != "" {
		c.Sharing = s
	}
	if _, ok := os.LookupEnv("SEEDNS_DOH"); ok {
		c.Upstreams = nil
	}
	if s := os.Getenv("SEEDNS_UPSTREAMS"); s != "" {
		c.Upstreams = strings.Split(s, ",")
	}
	if s := os.Getenv("SEEDNS_PROFILE"); s != "" {
		c.Resources.Profile = s
	}
}
