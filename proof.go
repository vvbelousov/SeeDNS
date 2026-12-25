package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Only exact positive A/AAAA RRsets from the public seed catalog are portable.
// A proof is ordered root DNSKEY, (DS, DNSKEY)*, answer. No remote AD bit is trusted.
type Proof struct {
	Name  string
	Type  uint16
	Until int64
	Chain [][]byte
}

var invalid = errors.New("invalid or unsupported DNSSEC proof")

// IANA root-anchors.xml, KSK-2017 and KSK-2024. Review before each release.
var anchors = []*dns.DS{
	{KeyTag: 20326, Algorithm: 8, DigestType: 2, Digest: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
	{KeyTag: 38696, Algorithm: 8, DigestType: 2, Digest: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"},
}

func rrset(wire []byte, name string, typ uint16) ([]dns.RR, []*dns.RRSIG, error) {
	var m dns.Msg
	if len(wire) > 16384 || m.Unpack(wire) != nil || !m.Response || m.Truncated || m.Rcode != dns.RcodeSuccess || len(m.Answer) > 48 {
		return nil, nil, invalid
	}
	var records []dns.RR
	var sigs []*dns.RRSIG
	for _, r := range m.Answer {
		h := r.Header()
		if h.Class != dns.ClassINET || !strings.EqualFold(h.Name, name) {
			return nil, nil, invalid
		}
		if sig, ok := r.(*dns.RRSIG); ok && sig.TypeCovered == typ {
			sigs = append(sigs, sig)
		} else if h.Rrtype == typ {
			records = append(records, r)
		} else {
			return nil, nil, invalid
		}
	}
	if len(records) == 0 || len(sigs) == 0 || len(sigs) > 6 {
		return nil, nil, invalid
	}
	return records, sigs, nil
}

func checkSet(set []dns.RR, sigs []*dns.RRSIG, keys []*dns.DNSKEY, signer string, now time.Time) (*dns.RRSIG, int64, error) {
	for _, s := range sigs {
		if !strings.EqualFold(s.SignerName, signer) || !s.ValidityPeriod(now) || int(s.Labels) != dns.CountLabel(set[0].Header().Name) {
			continue
		}
		for _, k := range keys {
			if k.Flags&256 == 0 || k.Flags&128 != 0 || k.Protocol != 3 || k.KeyTag() != s.KeyTag || k.Algorithm != s.Algorithm {
				continue
			}
			switch k.Algorithm {
			case 8, 10, 13, 14, 15:
			default:
				continue
			}
			if s.Verify(k, set) != nil {
				continue
			}
			limit := min(int64(s.Expiration), now.Unix()+int64(min(s.OrigTtl, s.Hdr.Ttl)))
			for _, r := range set {
				limit = min(limit, now.Unix()+int64(r.Header().Ttl))
			}
			return s, limit, nil
		}
	}
	return nil, 0, invalid
}

func matches(k *dns.DNSKEY, ds []*dns.DS) bool {
	for _, d := range ds {
		if (d.DigestType != 2 && d.DigestType != 4) || k.KeyTag() != d.KeyTag || k.Algorithm != d.Algorithm {
			continue
		}
		if got := k.ToDS(d.DigestType); got != nil && strings.EqualFold(got.Digest, d.Digest) {
			return true
		}
	}
	return false
}

func publicIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range []string{"100.64.0.0/10", "198.18.0.0/15", "0.0.0.0/8", "240.0.0.0/4", "64:ff9b::/96"} {
		if netip.MustParsePrefix(prefix).Contains(a) {
			return false
		}
	}
	return true
}

func verify(p Proof, roots []*dns.DS, now time.Time) (*dns.Msg, int64, error) {
	fail := func() (*dns.Msg, int64, error) { return nil, 0, invalid }
	labels := dns.SplitDomainName(p.Name)
	if len(labels) < 2 || len(labels) > 5 || p.Type != dns.TypeA && p.Type != dns.TypeAAAA || len(p.Chain) != 2*len(labels)+2 {
		return fail()
	}
	ds := roots
	var parent []*dns.DNSKEY
	zone := "."
	expiry := min(p.Until, now.Unix()+3600)
	for i := 0; i <= len(labels); i++ {
		if i > 0 {
			child := strings.Join(labels[len(labels)-i:], ".") + "."
			rr, sigs, err := rrset(p.Chain[2*i-1], child, dns.TypeDS)
			if err != nil {
				return fail()
			}
			_, until, err := checkSet(rr, sigs, parent, zone, now)
			if err != nil {
				return fail()
			}
			expiry = min(expiry, until)
			ds = nil
			for _, r := range rr {
				ds = append(ds, r.(*dns.DS))
			}
			zone = child
		}
		rr, sigs, err := rrset(p.Chain[2*i], zone, dns.TypeDNSKEY)
		if err != nil {
			return fail()
		}
		parent = nil
		var trusted []*dns.DNSKEY
		for _, r := range rr {
			k := r.(*dns.DNSKEY)
			if len(k.PublicKey) > 1400 {
				return fail()
			}
			parent = append(parent, k)
			if matches(k, ds) {
				trusted = append(trusted, k)
			}
		}
		_, until, err := checkSet(rr, sigs, trusted, zone, now)
		if err != nil {
			return fail()
		}
		expiry = min(expiry, until)
	}
	rr, sigs, err := rrset(p.Chain[len(p.Chain)-1], zone, p.Type)
	if err != nil {
		return fail()
	}
	sig, until, err := checkSet(rr, sigs, parent, zone, now)
	if err != nil {
		return fail()
	}
	expiry = min(expiry, until)
	if expiry <= now.Unix() {
		return fail()
	}
	for _, r := range rr {
		var a netip.Addr
		switch v := r.(type) {
		case *dns.A:
			a, _ = netip.AddrFromSlice(v.A)
		case *dns.AAAA:
			a, _ = netip.AddrFromSlice(v.AAAA)
		default:
			return fail()
		}
		if !publicIP(a) {
			return fail()
		}
	}
	m := new(dns.Msg)
	m.SetQuestion(zone, p.Type)
	m.Response = true
	m.AuthenticatedData = true
	m.Answer = append(rr, sig)
	return m, expiry, nil
}

type getRR func(context.Context, string, uint16) ([]byte, error)

func makeProof(ctx context.Context, name string, typ uint16, get getRR) (Proof, error) {
	labels := dns.SplitDomainName(name)
	order := []dns.Question{{Name: ".", Qtype: dns.TypeDNSKEY}}
	for i := len(labels) - 1; i >= 0; i-- {
		child := strings.Join(labels[i:], ".") + "."
		order = append(order, dns.Question{Name: child, Qtype: dns.TypeDS}, dns.Question{Name: child, Qtype: dns.TypeDNSKEY})
	}
	order = append(order, dns.Question{Name: name, Qtype: typ})
	p := Proof{Name: name, Type: typ, Until: time.Now().Unix() + 3600}
	for _, q := range order {
		b, err := get(ctx, q.Name, q.Qtype)
		if err != nil {
			return p, fmt.Errorf("%s: %w", q.Name, err)
		}
		p.Chain = append(p.Chain, b)
	}
	return p, nil
}
