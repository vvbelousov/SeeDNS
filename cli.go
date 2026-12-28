package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// A per-run path prevents stale flush requests from surviving a restart.
// No admin port, signals to a potentially stale PID or Unix socket required.
func (r *resolver) control(ctx context.Context) {
	dir := r.cfg.Data
	path := filepath.Join(dir, "control")
	token := rand.Text()
	tmp := filepath.Join(dir, ".control-"+token)
	if os.WriteFile(tmp, []byte(token), 0600) != nil || os.Rename(tmp, path) != nil {
		return
	}
	defer os.Remove(path)
	req := filepath.Join(dir, "flush-"+token)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if st, e := os.Lstat(req); e == nil && st.Mode().IsRegular() {
				if r.flush() == nil {
					_ = os.Remove(req)
				}
			}
		}
	}
}
func requestFlush(dir string) error {
	token, e := os.ReadFile(filepath.Join(dir, "control"))
	if e != nil {
		return e
	}
	if len(token) < 20 || !filepath.IsLocal(string(token)) || strings.ContainsAny(string(token), "/\\") {
		return fmt.Errorf("invalid control file")
	}
	req := filepath.Join(dir, "flush-"+string(token))
	f, e := os.OpenFile(req, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_ = f.Close()
	defer os.Remove(req)
	for i := 0; i < 60; i++ {
		time.Sleep(100 * time.Millisecond)
		if _, err := os.Lstat(req); os.IsNotExist(err) {
			fmt.Println("DNS caches cleared. Automatic refresh remains active.")
			return nil
		}
	}
	return fmt.Errorf("no flush acknowledgement from daemon")
}
func cli() error {
	cmd := strings.Join(os.Args[1:], " ")
	if cmd == "cache show" || len(os.Args) >= 3 && os.Args[1] == "cache" && os.Args[2] == "show" {
		if len(os.Args) < 4 || len(os.Args) > 5 || os.Args[1] != "cache" || os.Args[2] != "show" {
			return fmt.Errorf("usage: seedns cache show NAME [TYPE]")
		}
		cmd = "cache show"
	}
	switch cmd {
	case "version":
		fmt.Println("SeeDNS", version)
		return nil
	case "cache show", "status", "diagnostics", "doctor", "peers", "cache stats", "cache flush", "network stats":
	default:
		return fmt.Errorf("usage: seedns status | diagnostics | peers | doctor | cache stats | cache show NAME [TYPE] | cache flush | network stats | version")
	}
	c, e := config()
	if e != nil {
		return e
	}
	tr := &http.Transport{}
	client := http.Client{Timeout: 6 * time.Second, Transport: tr}
	if cmd == "cache flush" {
		return requestFlush(c.Data)
	}
	path := "/v1/status"
	if cmd == "cache show" {
		typ := "A"
		if len(os.Args) == 5 {
			typ = os.Args[4]
		}
		path = "/v1/cache?name=" + url.QueryEscape(os.Args[3]) + "&type=" + url.QueryEscape(typ)
	}
	if cmd == "diagnostics" {
		path = "/v1/diagnostics"
	}
	resp, e := client.Get("http://" + c.UI + path)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status: %s", resp.Status)
	}
	var v map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	switch cmd {
	case "diagnostics":
		return enc.Encode(v)
	case "peers":
		return enc.Encode(v["peers"])
	case "cache stats":
		return enc.Encode(v["cache"])
	case "network stats":
		return enc.Encode(v["network"])
	case "doctor":
		return diagnose(c, v)
	}
	if s, ok := v["statistics"].(map[string]any); ok {
		delete(s, "history")
	}
	return enc.Encode(v)
}
func diagnose(c Config, v map[string]any) error {
	nw, ok := v["network"].(map[string]any)
	if !ok {
		return fmt.Errorf("missing network status, check daemon version")
	}
	fmt.Printf("SeeDNS %v  %v / %v  %v\n", v["version"], v["mode"], v["state"], v["id"])
	for _, proto := range []string{"udp", "tcp"} {
		q := question(".", dns.TypeANY, false)
		a, _, err := (&dns.Client{Net: proto, Timeout: 2 * time.Second}).Exchange(q, c.DNS)
		if err != nil || a.Rcode != dns.RcodeRefused {
			return fmt.Errorf("DNS %s listener check failed", proto)
		}
		fmt.Println("OK DNS", proto, c.DNS, "(local refusal test)")
	}
	fmt.Printf("DHT %v  topic %v  direct %v  relay %v  AutoNAT %v  relay addresses %v\n", v["routing"], v["topicPeers"], nw["direct"], nw["relayed"], nw["reachability"], nw["relayAddresses"])
	delay := func(key string) string {
		if x, ok := nw[key].(float64); ok && x >= 0 {
			return fmt.Sprintf("%.0f ms", x)
		}
		return "pending"
	}
	last := v["lastSnapshot"]
	fmt.Printf("Stage %v  NAT UDP %v / TCP %v  relay %v (%v reservations, %v candidates)\n", nw["stage"], nw["natUDP"], nw["natTCP"], nw["relayState"], nw["relayReservations"], nw["relayCandidates"])
	fmt.Printf("PEX learned %v  restored %v  retrying %v  recovered %v\n", nw["pexLearned"], nw["restored"], nw["backoff"], nw["reconnects"])
	if nw["lastFailure"] != "" {
		fmt.Printf("Last failed pull %v (%v seconds ago)\n", nw["lastFailure"], nw["failureAgoSeconds"])
	}
	if nw["firstSnapshotMs"] == float64(-1) {
		last = "none"
	}
	fmt.Printf("Snapshots %v attempts / %v failed  last %v  first %s\n", nw["attempts"], nw["failures"], last, delay("firstSnapshotMs"))
	fmt.Printf("DNSSEC %v/%v  imports %v  first import %s\n", v["verified"], v["catalog"], v["imports"], delay("firstImportMs"))
	if cache, ok := v["cache"].(map[string]any); ok {
		if em, ok := cache["emergency"].(map[string]any); ok {
			fmt.Printf("Strategy %v  emergency active %v  retained %v  window %vh  pinned exchange %v\n", cache["strategy"], em["active"], em["retained"], em["maxAgeHours"], em["peerExchange"])
			if cache["clockOK"] == false {
				fmt.Println("WARN clock jump detected. Check system time and restart SeeDNS.")
			}
		}
		if d, ok := cache["dynamic"].(map[string]any); ok {
			fmt.Printf("Dynamic %v  fresh %v/%v  promoted %v  refreshed %v\n", d["mode"], d["active"], d["limit"], d["promotions"], d["refreshes"])
			fmt.Printf("Group lookups %v  hits %v  DHT searches %v  announcements %v\n", d["lookups"], d["hits"], d["dhtSearches"], d["advertisements"])
		}
	}
	if c.Mode == "public" && v["routing"] == float64(0) {
		fmt.Println("WARN no DHT routes yet. Check bootstrap DNS and outbound TCP/UDP.")
	}
	if nw["firstSnapshotMs"] == float64(-1) {
		fmt.Println("WARN no verified snapshot exchange yet. Check reachable peers or relay volunteers.")
	}
	if nw["reachability"] == "Private" && nw["relayAddresses"] == float64(0) {
		fmt.Println("WARN no relay reservation visible. Inbound connectivity may be limited.")
	}
	if v["imports"] == float64(0) {
		fmt.Println("INFO no newer peer records accepted since startup. Compare catalogs and clocks.")
	}
	endpoints, _ := v["upstreams"].([]any)
	for _, raw := range endpoints {
		u, _ := raw.(map[string]any)
		fmt.Printf("Upstream %v %v %v ms\n", u["address"], u["state"], u["latencyMs"])
	}
	if len(endpoints) == 0 {
		fmt.Println("Public upstreams disabled")
	}
	return nil
}
