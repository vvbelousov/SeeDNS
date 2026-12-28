package main

import (
	"encoding/json"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/prometheus/client_golang/prometheus"
)

type sample struct {
	Time    int64  `json:"time"`
	Queries uint64 `json:"queries"`
	Hits    uint64 `json:"hits"`
	P2P     uint64 `json:"p2p"`
	Failed  uint64 `json:"failed"`
	Micros  uint64 `json:"micros"`
}
type statistics struct {
	sync.Mutex
	total           sample
	history         map[string][]sample
	recent          []int64
	counts          map[string]uint64
	latency         prometheus.Histogram
	sources         *prometheus.CounterVec
	rejects         prometheus.Counter
	rejected, bogus atomic.Uint64
}

var intervals = map[string]int64{"hour": 60, "day": 900, "week": 3600, "month": 21600}
var windows = map[string]int64{"hour": 3600, "day": 86400, "week": 7 * 86400, "month": 30 * 86400}

func newStatistics(db *pebble.DB) *statistics {
	s := &statistics{counts: map[string]uint64{}, history: map[string][]sample{}, latency: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "seedns_dns_duration_seconds", Help: "DNS response time", Buckets: prometheus.ExponentialBuckets(0.00005, 2, 19)}), sources: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "seedns_dns_answers_total", Help: "Requests by answer source"}, []string{"source"}), rejects: metric("rejected_answers")}
	if b, cl, e := db.Get([]byte("history")); e == nil {
		defer cl.Close()
		var h map[string][]sample
		if json.Unmarshal(b, &h) == nil && h != nil {
			s.history = h
		}
	}
	return s
}
func (s *statistics) save(db *pebble.DB) {
	s.Lock()
	b, e := json.Marshal(s.history)
	s.Unlock()
	if e == nil {
		_ = db.Set([]byte("history"), b, pebble.Sync)
	}
}
func (s *statistics) reject() { s.rejects.Inc(); s.rejected.Add(1) }
func (s *statistics) record(start time.Time, source string, hit bool, code int) {
	elapsed := time.Since(start)
	s.latency.Observe(elapsed.Seconds())
	s.sources.WithLabelValues(source).Inc()
	s.Lock()
	defer s.Unlock()
	now := time.Now().Unix()
	add := func(v *sample) {
		v.Queries++
		v.Micros += uint64(elapsed.Microseconds())
		if hit {
			v.Hits++
		}
		if source == "p2p" || source == "remote-trusted" || source == "remote-secure" || source == "stale-peer" || source == "trusted" {
			v.P2P++
		}
		if code != 0 && code != 3 {
			v.Failed++
		}
	}
	s.counts[source]++
	at := int(s.total.Queries % 4096)
	if len(s.recent) < 4096 {
		s.recent = append(s.recent, 0)
	}
	s.recent[at] = elapsed.Microseconds()
	add(&s.total)
	for name, step := range intervals {
		h := s.history[name]
		bucket := now - now%step
		if len(h) == 0 || h[len(h)-1].Time != bucket {
			for len(h) > 0 && (h[0].Time <= bucket-windows[name] || h[0].Time > bucket) {
				h = h[1:]
			}
			h = append(h, sample{Time: bucket})
			s.history[name] = h
		}
		add(&h[len(h)-1])
	}
}
func (s *statistics) summary() map[string]any {
	s.Lock()
	defer s.Unlock()
	h := map[string][]sample{}
	for name, step := range intervals {
		now := time.Now().Unix()
		last := now - now%step
		v := s.history[name]
		i := 0
		for b := last - windows[name] + step; b <= last; b += step {
			for i < len(v) && v[i].Time < b {
				i++
			}
			pt := sample{Time: b}
			if i < len(v) && v[i].Time == b {
				pt = v[i]
			}
			h[name] = append(h[name], pt)
		}
	}
	l := append([]int64(nil), s.recent...)
	sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
	pct := func(q float64) float64 {
		if len(l) == 0 {
			return 0
		}
		return float64(l[int(math.Ceil(float64(len(l))*q))-1]) / 1000
	}
	n := float64(max(1, s.total.Queries))
	counts := map[string]uint64{}
	for k, v := range s.counts {
		counts[k] = v
	}
	return map[string]any{"queries": s.total.Queries, "hits": s.total.Hits, "failed": s.total.Failed, "hitRatio": float64(s.total.Hits) / n, "p2p": s.total.P2P, "rejected": s.rejected.Load(), "bogus": s.bogus.Load(), "avgMs": float64(s.total.Micros) / n / 1000, "p95Ms": pct(.95), "p99Ms": pct(.99), "sources": counts, "history": h}
}
func (r *resolver) cacheStatus() map[string]any {
	dynamic := r.dynamicStats()
	counts := map[string]int{"SECURE": 0, "LOCAL": 0, "TRUSTED": 0, "UNVERIFIED": 0, "STALE": 0}
	now := time.Now().Unix()
	for _, k := range r.trust.keys() {
		if r.trust.lookup(k).until > now {
			counts["TRUSTED"]++
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	material := 0
	snapshotVotes := counts["TRUSTED"]
	for _, entries := range []map[string]cacheEntry{r.private, r.shared} {
		for _, e := range entries {
			switch {
			case e.until <= now:
				counts["STALE"]++
			case e.source == "validation":
				material++
			case e.source == "remote-trusted":
				counts["TRUSTED"]++
			case e.shared:
				counts["SECURE"]++
			case e.source == "local":
				counts["LOCAL"]++
			default:
				counts["UNVERIFIED"]++
			}
		}
	}
	return map[string]any{"emergency": map[string]any{"enabled": r.cfg.Emergency.enabled(), "active": r.emergencyReady(), "maxAgeHours": r.cfg.Emergency.Hours, "retained": len(r.archive), "peerExchange": len(r.cfg.Emergency.Peers) > 0}, "clockOK": r.clockOK(), "strategy": r.cfg.Strategy, "dynamic": dynamic, "validationPackets": material, "levels": counts, "bogusRejected": r.stats.bogus.Load(), "entries": len(r.private) + len(r.shared) + snapshotVotes - counts["STALE"] - material, "packetBytes": r.bytes, "dbBytes": r.db.Metrics().DiskSpaceUsage()}
}
func (r *resolver) flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	batch := r.db.NewBatch()
	defer batch.Close()
	for _, prefix := range []string{"proof", "dynamic", "origin"} {
		if e := batch.DeleteRange([]byte(prefix+"/"), []byte(prefix+"0"), nil); e != nil {
			return e
		}
	}
	if e := batch.Commit(pebble.Sync); e != nil {
		return e
	}
	clear(r.private)
	clear(r.shared)
	clear(r.archive)
	clear(r.hot)
	clear(r.pending)
	clear(r.interests)
	r.bytes = 0
	r.trust.Lock()
	clear(r.trust.local)
	clear(r.trust.votes)
	r.trust.Unlock()
	return nil
}
