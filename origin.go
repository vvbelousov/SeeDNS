package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/miekg/dns"
)

// Local metadata lives outside the wire proof. A successful import records
// the authenticated last hop, never an assertion about earlier publishers.
type provenance struct {
	Source string `json:"source"`
	Peer   string `json:"peer,omitempty"`
	At     int64  `json:"acceptedAt"`
	Until  int64  `json:"expiresAt"`
}

func (r *resolver) originKey(k string) []byte { return []byte("origin/" + string(r.storageKey(k))) }
func (r *resolver) savePublic(k string, b []byte, p provenance) error {
	batch := r.db.NewBatch()
	defer batch.Close()
	meta, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err = batch.Set(r.storageKey(k), b, nil); err != nil {
		return err
	}
	if err = batch.Set(r.originKey(k), meta, nil); err != nil {
		return err
	}
	return batch.Commit(pebble.Sync)
}
func (r *resolver) deletePublic(k string) error {
	batch := r.db.NewBatch()
	defer batch.Close()
	if e := batch.Delete(r.storageKey(k), nil); e != nil {
		return e
	}
	if e := batch.Delete(r.originKey(k), nil); e != nil {
		return e
	}
	return batch.Commit(nil)
}
func (r *resolver) origin(k string, until int64) provenance {
	if b, c, e := r.db.Get(r.originKey(k)); e == nil {
		defer c.Close()
		var v provenance
		if json.Unmarshal(b, &v) == nil && v.Until == until {
			return v
		}
	}
	return provenance{Source: "unknown", Until: until}
}

// Inspect only the requested cache key on loopback. Never trigger a DNS
// lookup, create a demand counter or return a list of browsing history.
func (r *resolver) inspect(n string, t uint16, do bool) map[string]any {
	k := key(n, t)
	now := time.Now().Unix()
	out := map[string]any{"name": n, "type": dns.TypeToString[t], "status": "miss", "do": do}
	r.mu.RLock()
	defer r.mu.RUnlock()
	v := r.shared[k]
	deadline := v.until
	if deadline == 0 {
		deadline = r.archive[k]
	}
	if v.until <= now {
		v = r.alias(n, t, now)
		if v.until <= now {
			v = r.private[k+"/"+strconv.FormatBool(do)]
		}
		if v.until <= now {
			v = r.private[k+"/remote"]
		}
		if v.until <= now {
			v = r.trust.lookup(k)
		}
	}
	if v.until > now {
		out["status"] = "fresh"
		out["source"] = v.source
		out["providers"] = v.providers
		out["ttl"] = v.until - now
		out["expiresAt"] = v.until
		out["dnssec"] = v.shared
		if v.until == r.shared[k].until {
			out["origin"] = r.origin(k, deadline)
		}
	} else if r.withinWindow(deadline, now) {
		out["status"] = "expired"
		out["origin"] = r.origin(k, deadline)
		out["expiredSeconds"] = now - deadline
		out["emergencyReady"] = r.emergencyReady()
	}
	return out
}
func (r *resolver) inspectHandler(w http.ResponseWriter, q *http.Request) {
	params := q.URL.Query()
	n, e := domain(params.Get("name"))
	t := dns.StringToType[strings.ToUpper(params.Get("type"))]
	if e != nil || !portable[t] {
		http.Error(w, "expected name and supported type", 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(r.inspect(n, t, params.Get("do") != "false"))
}
