package main

import (
	"fmt"
	"net/netip"

	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

type Bootstrap struct {
	UseDefaults *bool    `yaml:"use_defaults"`
	Custom      []string `yaml:"custom"`
}

func (c Config) bootstrapCheck() error {
	if c.Mode == "private" && len(c.Bootstrap.Custom) > 0 {
		return fmt.Errorf("private networks use peers, not bootstrap.custom")
	}
	_, err := c.bootstrapPeers()
	return err
}
func (c Config) bootstrapPeers() ([]peer.AddrInfo, error) {
	if len(c.Bootstrap.Custom) > 32 {
		return nil, fmt.Errorf("at most 32 bootstrap addresses")
	}
	var list []peer.AddrInfo
	if c.Mode == "public" && (c.Bootstrap.UseDefaults == nil || *c.Bootstrap.UseDefaults) {
		list = dht.GetDefaultBootstrapPeerAddrInfos()
	}
	for _, raw := range c.Bootstrap.Custom {
		p, e := peer.AddrInfoFromString(raw)
		if e != nil || len(p.Addrs) == 0 {
			return nil, fmt.Errorf("invalid bootstrap multiaddr %q", raw)
		}
		list = append(list, *p)
	}
	return list, nil
}

// Only the exact address AND peer ID supplied by the operator may bypass
// the public address gate. Discovered addresses never inherit that exception.
func (g gate) pinnedAddr(id peer.ID, a ma.Multiaddr) bool {
	for _, p := range g.pinned {
		if p.ID == id && ma.Contains(p.Addrs, a) {
			return true
		}
	}
	return false
}

// Each identity counts once per distinct prefix or relay across all transports.
func routeGroups(p peer.AddrInfo) map[string]int {
	groups := map[string]int{}
	for _, a := range p.Addrs {
		if len(a) < 2 {
			continue
		}
		if a[len(a)-1].Protocol().Code == ma.P_CIRCUIT {
			groups["relay/"+a[len(a)-2].Value()] = 8
			continue
		}
		ip, e := netip.ParseAddr(a[0].Value())
		if e != nil {
			continue
		}
		ip = ip.Unmap()
		prefix := func(bits int) string { return netip.PrefixFrom(ip, bits).Masked().String() }
		if ip.Is4() {
			groups[prefix(24)] = 4
			groups[prefix(16)] = 16
		} else {
			groups[prefix(48)] = 4
		}
	}
	return groups
}
func diverse(known map[peer.ID]peer.AddrInfo, p peer.AddrInfo) bool {
	if len(known) < 4 {
		return true
	}
	remaining := routeGroups(p)
	for id, v := range known {
		if id == p.ID {
			continue
		}
		for k := range routeGroups(v) {
			if _, ok := remaining[k]; ok {
				remaining[k]--
				if remaining[k] <= 0 {
					return false
				}
			}
		}
	}
	return true
}
