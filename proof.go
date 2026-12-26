package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Only exact positive RRsets from the public seed catalog are portable.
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
	if !boundedPacket(wire) || m.Unpack(wire) != nil || !m.Response || m.Truncated || m.Rcode != dns.RcodeSuccess || len(m.Answer) > 48 {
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

func checkSet(set []dns.RR, sigs []*dns.RRSIG, keys []*dns.DNSKEY, signer string, now time.Time, budget *int) (*dns.RRSIG, int64, error) {
	if len(set) == 0 || set[0] == nil {
		return nil, 0, invalid
	}
	for _, s := range sigs {
		if s == nil || !strings.EqualFold(s.SignerName, signer) || !s.ValidityPeriod(now) || int(s.Labels) != dns.CountLabel(set[0].Header().Name) {
			continue
		}
		for _, k := range keys {
			if k == nil || k.Flags&256 == 0 || k.Flags&128 != 0 || k.Protocol != 3 || k.KeyTag() != s.KeyTag || k.Algorithm != s.Algorithm {
				continue
			}
			switch k.Algorithm {
			case 8, 10, 13, 14, 15:
			default:
				continue
			}
			if *budget <= 0 {
				return nil, 0, invalid
			}
			*budget--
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
		if d == nil || (d.DigestType != 2 && d.DigestType != 4) || k.KeyTag() != d.KeyTag || k.Algorithm != d.Algorithm {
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
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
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
	if len(p.Name) > 255 || !portable[p.Type] || !dns.IsFqdn(p.Name) || len(p.Chain) < 2 || len(p.Chain) > 32 || len(p.Chain)%2 != 0 {
		return fail()
	}
	size := 0
	for _, packet := range p.Chain {
		size += len(packet)
		if size > maxProof || !boundedPacket(packet) {
			return fail()
		}
	}
	budget := 64
	depth := len(p.Chain)/2 - 1
	ds := roots
	var parent []*dns.DNSKEY
	zone := "."
	expiry := min(p.Until, now.Unix()+3600)
	for i := 0; i <= depth; i++ {
		if i > 0 {
			var part dns.Msg
			if part.Unpack(p.Chain[2*i-1]) != nil || len(part.Answer) == 0 {
				return fail()
			}
			child := strings.ToLower(part.Answer[0].Header().Name)
			if child == zone || !dns.IsSubDomain(zone, child) || !dns.IsSubDomain(child, p.Name) {
				return fail()
			}
			rr, sigs, err := rrset(p.Chain[2*i-1], child, dns.TypeDS)
			if err != nil {
				return fail()
			}
			_, until, err := checkSet(rr, sigs, parent, zone, now, &budget)
			if err != nil {
				return fail()
			}
			expiry = min(expiry, until)
			ds = nil
			for _, r := range rr {
				d, ok := r.(*dns.DS)
				if !ok || d == nil {
					return fail()
				}
				ds = append(ds, d)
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
			k, ok := r.(*dns.DNSKEY)
			if !ok || k == nil || len(k.PublicKey) > 1400 {
				return fail()
			}
			parent = append(parent, k)
			if matches(k, ds) {
				trusted = append(trusted, k)
			}
		}
		_, until, err := checkSet(rr, sigs, trusted, zone, now, &budget)
		if err != nil {
			return fail()
		}
		expiry = min(expiry, until)
	}
	if !dns.IsSubDomain(zone, p.Name) || p.Type == dns.TypeDS && zone == p.Name || p.Type == dns.TypeDNSKEY && zone != p.Name {
		return fail()
	}
	rr, sigs, err := rrset(p.Chain[len(p.Chain)-1], p.Name, p.Type)
	if err != nil {
		return fail()
	}
	sig, until, err := checkSet(rr, sigs, parent, zone, now, &budget)
	if err != nil {
		return fail()
	}
	expiry = min(expiry, until)
	if expiry <= now.Unix() {
		return fail()
	}
	if p.Type == dns.TypeCNAME && len(rr) != 1 || !safeRecords(rr) {
		return fail()
	}
	m := new(dns.Msg)
	m.SetQuestion(p.Name, p.Type)
	m.Response = true
	m.AuthenticatedData = true
	m.Answer = append(rr, sig)
	return m, expiry, nil
}

type getRR func(context.Context, string, uint16) ([]byte, error)

func makeProof(ctx context.Context, name string, typ uint16, get getRR) (Proof, error) {
	p := Proof{Name: name, Type: typ, Until: time.Now().Unix() + 3600}
	b, e := get(ctx, name, typ)
	if e != nil {
		return p, e
	}
	_, sigs, e := rrset(b, name, typ)
	if e != nil {
		return p, e
	}
	p.Chain = append(p.Chain, b)
	// Follow the signed delegation path upwards. Host labels need no DS.
	zone := strings.ToLower(sigs[0].SignerName)
	if !dns.IsSubDomain(zone, name) {
		return p, invalid
	}
	for zone != "." {
		if len(p.Chain) >= 31 {
			return p, invalid
		}
		keys, err := get(ctx, zone, dns.TypeDNSKEY)
		if err != nil {
			return p, err
		}
		ds, err := get(ctx, zone, dns.TypeDS)
		if err != nil {
			return p, err
		}
		_, ss, err := rrset(ds, zone, dns.TypeDS)
		if err != nil {
			return p, err
		}
		parent := strings.ToLower(ss[0].SignerName)
		if zone == parent || !dns.IsSubDomain(parent, zone) {
			return p, invalid
		}
		p.Chain = append(p.Chain, keys, ds)
		zone = parent
	}
	root, err := get(ctx, ".", dns.TypeDNSKEY)
	if err != nil {
		return p, err
	}
	p.Chain = append(p.Chain, root)
	for i, j := 0, len(p.Chain)-1; i < j; i, j = i+1, j-1 {
		p.Chain[i], p.Chain[j] = p.Chain[j], p.Chain[i]
	}
	return p, nil
}

// Bound the header counts before unpacking even the preliminary delegation.
func boundedPacket(b []byte) bool {
	if len(b) < 12 || len(b) > 16384 {
		return false
	}
	count := func(i int) int { return int(binary.BigEndian.Uint16(b[i:])) }
	return count(4) <= 1 && count(6) <= 48 && count(8)+count(10) <= 64
}
