# SeeDNS

**Seed + DNS. See + DNS.** Seed a cache with verifiable records and see what your node has learned.

[Русский](README.ru.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) · [CI](https://github.com/vvbelousov/SeeDNS/actions) · [Apache 2.0](LICENSE)

SeeDNS is an early Go implementation of a cooperative DNS cache. One executable, one container. It uses standard domain names. Start without an account, a list of trusted certificates or a hosted SeeDNS coordinator.

**0.6.0 preview** learns new DNSSEC records from the mesh and can publish popular names with explicit opt-in. The default catalog requests ten A/AAAA sets from five zones. Local DNS can look up arbitrary names through encrypted upstreams. Coverage varies with signatures, TTLs and available peers. This is experimental software.

## Run on Linux

With Docker Engine and Compose v2:

```sh
git clone https://github.com/vvbelousov/SeeDNS.git
cd SeeDNS
docker compose up -d --build
dig @127.0.0.1 -p 53053 cloudflare.com A +dnssec
dig @127.0.0.1 -p 53053 google.com A +tcp
docker compose exec seedns /seedns doctor
```

With a published edge image and registry access:

```sh
docker run -d --name seedns --restart unless-stopped --network host \
  -v seedns-data:/data ghcr.io/vvbelousov/seedns:edge
```

Use one method at a time. Host networking keeps the local DNS and dashboard on loopback. The service does not change your system resolver. Keep a working system resolver for DoH hostnames and libp2p bootstrap DNS. Synchronize the clock. Back up the data volume and never copy the identity to another active node.

| Address | Purpose |
|---|---|
| 127.0.0.1:53053 UDP/TCP | Local DNS |
| 0.0.0.0:53054 UDP/TCP | QUIC v1 and TCP libp2p, no DNS recursion |
| 127.0.0.1:53057 | [Dashboard](http://127.0.0.1:53057/), /healthz, /v1/status, /metrics |

## Upgrading from 0.5 to 0.6 and testing on two hosts

Keep the existing volume, Compose project name and YAML. Ordinary replication works with 0.5. Both ends need 0.6 for remote resolution. Remove `remote_resolution` before downgrading. Older records can report an unknown origin until refreshed.

Remote resolution is off by default. A node with working DoH can answer an authorized client's cache miss without a manual warmup or popular sharing. Run `curl -fsS http://127.0.0.1:53057/v1/status | jq -r .id` on each host and verify IDs out of band. A route through discovery or `peers` is required. Private mode requires reciprocal addresses in `peers`.

Add the block to your active YAML. To use a separate file, copy the example to `seedns.yaml` and set `SEEDNS_CONFIG_FILE=./seedns.yaml` in `.env`. On SELinux, set `SEEDNS_CONFIG_LABEL=,Z` there if a dedicated configuration file needs private relabeling. Use `,z` for a configuration shared across containers.

**Provider with working DoH** accepts questions only from the client below.

```yaml
remote_resolution:
  clients: ["CLIENT_PEER_ID"]
  domains: [vk.com, ya.ru, akamai.com]
```

**Client** runs with `SEEDNS_DOH=off` for this test. Replace both placeholder IDs.

```yaml
remote_resolution:
  providers: ["PROVIDER_PEER_ID"]
  domains: [vk.com, ya.ru, akamai.com]
  unsigned_threshold: 1
  max_ttl: 60
```

Every provider learns your ID, exact name, type and timing. Empty `domains` permits all eligible public names. Entries match exact names only. Define private zones and exclusions on both sides. A and AAAA are supported. The default `unsigned_threshold: 0` requires DNSSEC. A value of 1 requires exactly one provider and explicit names. That operator can substitute unsigned addresses, including by stripping signatures. For independent operators use a threshold of two or more matching IP sets. GeoDNS can prevent agreement. Unsigned CNAME chains are unsupported.

Update the code on both machines. Run `docker compose up -d --build --force-recreate` on the provider. On the client use the same Compose project name as before.

```sh
SEEDNS_DOH=off docker compose up -d --build --force-recreate
curl -fsS http://127.0.0.1:53057/v1/status | jq '{version,state,peers,remote}'
dig @127.0.0.1 -p 53053 vk.com A +dnssec +time=8 +tries=1
docker compose exec seedns /seedns cache show vk.com A
```

Look for `source: remote-trusted` and the expected provider ID in `providers`. Independent proof validation gives `remote-secure`. Check `remote.served` on the provider. Results are private to RAM, capped by the remaining TTL and `max_ttl` of 1–300 seconds. A fresh local or group answer can satisfy a request first. The `imports` counter tracks regular replication.

Inspect a replicated record with `docker compose exec seedns /seedns cache show akamai.com A` or `curl -fsS 'http://127.0.0.1:53057/v1/cache?name=akamai.com&type=A'`. This reads one key without issuing a DNS query. For public records `origin.peer` identifies the authenticated last hop of the accepted version through emergency retention. Earlier suppliers are unknown. Append `&do=false` for private upstream entries fetched without DO.

Offline group searches have a 350 ms budget when a retained emergency candidate or eligible provider exists. The overall DNS deadline is seven seconds. Short-lived verified sets with recent demand can refresh for 30 seconds after expiry while retained. Inspect `network.rendezvous`, `bucketAds` and `relayAds` for DHT results. Three unsuccessful hole punches for a peer trigger a cooldown while relay service remains available.

## Upgrading from 0.4 to 0.5

Keep your configuration and data volume. No reset or provider registration is required. Fresh exchange works with 0.4. Both endpoints need 0.5 for emergency exchange. The [example configuration](seedns.example.yaml) includes optional settings. Existing YAML gets the following new defaults.

- `strategy: adaptive` checks local cache, then starts encrypted DNS immediately while a provider is available. With all providers down, try peers first. Use `peer-first` for the previous ordering or `upstream-first` to attempt any eligible upstream retry before mesh. Local forwards remain isolated. A suspect reply allows only a fresh independently verified mesh fallback. Empty NXDOMAIN and NODATA with an enclosing SOA are cached privately per question and DO flag for the minimum of SOA TTL, MINIMUM, authority TTLs and 300 seconds. No DNSSEC denial validation.
- Three consecutive transport failures suspend an endpoint for 20 seconds. Root NS checks run in parallel every 30 seconds. A domain-specific SERVFAIL or REFUSED does not open the breaker. DoT reuses up to two idle connections per provider.
- `emergency.enabled` defaults to true. When public providers are disabled, or all have been down for at least 30 seconds, the node may use a previously public direct A/AAAA proof after exhausting fresh sources. This works even when isolated. `emergency.max_age_hours` defaults to 24 and permits 1–72. All signatures must still validate. No stale CNAME, private answers, negative data or unsigned votes. AD stays clear, TTL is at most 30 seconds and EDNS clients see EDE 3. Use `dig @127.0.0.1 -p 53053 ietf.org A +dnssec` without +short to see it. TTL expiry can hide a change of destination. Set enabled to false for fresh-only service.
- `emergency.peers` is empty by default. To exchange expired public sets, configure each end with the other’s Peer ID and enable dynamic sharing. Ensure reachability separately. A signed request-response exchange discloses a group, timing and identities. The publisher can misstate the previous deadline. The recipient checks DNSSEC locally and never republishes or stores the emergency response. Dashboard and diagnostics show emergency state and separate local and peer counts.
- With `trust.dynamic` use ordered `trust.regions` instead of `trust.publishers` for GeoDNS. Each region needs its own disjoint publisher IDs and exact quorum of at least two. The first qualifying region wins. Contradictions within that region block fallback. Never mix regions or reduce the threshold during an outage. Two publishers in different regions may legitimately disagree.
- Set `bootstrap.use_defaults: false` and set `bootstrap.custom` to reachable public Kademlia server multiaddresses. For a known SeeDNS node use `peers`. A regular public SeeDNS DHT client cannot replace a DHT server. Only exact manually configured private IP and Peer ID pairs bypass the public dial filter. Discovery remains public. For isolation use private mode, a separate volume and disable upstreams.
- WSS dialing through `peers` uses system TLS trust. To host, add a separate `/tls/ws` listener, mount certificate and key read-only and set `wss` as in the example. Restart after rotation. Explicit WSS routes can coexist with QUIC and TCP. PEX does not advertise WSS. There is no guarantee of connectivity through filtering or NAT.
- Public learned routes have per-prefix and relay quotas. A wall clock jump over one minute pauses public DNS until restart. Check time synchronization first. This cannot detect a bad initial clock. Compose uses a 3 GiB ceiling to accommodate all profiles. Set `SEEDNS_CONTAINER_MEMORY=512m` for a tighter home deployment, leaving headroom above the Go target.

## Connectivity in 0.4.0

Upgrade with `git pull --ff-only && docker compose up -d --build`. Retain the data volume and configuration. 0.4 reads 0.3 neighbors and continues snapshot exchange with 0.3. Signed peer exchange (PEX) requires two public 0.4 nodes.

SeeDNS is a caching DNS forwarder by default. Local cache hits take precedence. With the default strategy a public miss goes directly to Cloudflare DoH while it is available. Private zones configured in `forward` use only the designated local resolvers. Ordinary upstream answers remain local. Pinned sets refresh separately. The DHT carries group provider announcements. DNS data travels over peer streams.

QUIC, TCP and relayed routes use staggered dialing when available. AutoRelay seeks two reservations from SeeDNS volunteers and connected libp2p nodes advertising Circuit Relay v2. Hole punching can upgrade a relay path to direct. There is no guarantee of relay capacity or connectivity through restrictive NAT. Serving as a relay remains opt-in. A reachable volunteer with `relay: true` also provides rate-limited AutoNAT checks. SeeDNS does not enable UPnP port mapping.

Failed neighbors retry with backoff. Successful peers are retained in Pebble for up to a day. Address changes trigger rediscovery and reannouncement. PEX shares signed external routes and stable peer IDs, including relay paths. Recipients can retain this information. Use private mode to isolate peer discovery.

### Field check

1. Start three public nodes on separate networks with `peers: []`. Allow a few minutes for discovery and run `docker compose exec seedns /seedns doctor`.
2. Follow the new-name example below. Use a separate test installation with a fresh volume for offline checks. Disabling upstreams on a production resolver causes SERVFAIL on misses.
3. Stop the publisher after import. Confirm a cached answer on the second node within TTL. Start a fresh third node without upstreams while the publisher is down. Check its answer, imports and statistics.p2p. Restart the publisher and verify recovery.
4. Download diagnostics from the dashboard or run the command below on each host.

```sh
docker compose exec -T seedns /seedns diagnostics > seedns-diagnostics.json
```

The [local report](http://127.0.0.1:53057/v1/diagnostics) contains version, mode, uptime and aggregate counters. IP addresses, peer IDs, domain names, URLs, query history and raw errors are excluded. The detailed doctor, status and logs may include identifiers.

| Report field | Interpretation |
|---|---|
| network.stage | dht-bootstrap means no DHT routes, no-peers means no usable SeeDNS routes, connecting means dialing, retry-backoff means waiting, exchanging means a connected peer and a recent snapshot |
| network.natUDP / natTCP | Mapping estimates for private reachability only. Unknown includes insufficient observations. These values cannot establish CGNAT |
| network.relayCandidates / relayReservations / relayed | Candidates, distinct advertised relays, peers currently connected through a relay |
| network.lastFailure / failureAgoSeconds | Category and age of the last failed pull. It may have recovered |
| network.pexLearned / restored / reconnects | New PEX paths, restored neighbors, successful background retries |

## Dynamic exchange in 0.3.0

The catalog now pins names for recurring warmup. With `catalog: []` a new node can bootstrap entirely from available peers. Offline coverage depends on available proofs, signature validity and reachable providers.

| sharing | Behavior |
|---|---|
| community (default) | Find and relay verified public peer data. Do not originate new names from client queries |
| popular | Additionally contribute eligible, frequently requested A/AAAA records |
| off | Retain static catalog exchange only. Disable dynamic imports and group lookup |

During peer fallback the node asks neighbors for a group of records. Public nodes can also discover providers of that group via Kademlia. The peer search budget is 200 ms with upstreams or up to 2.5 seconds without them, subject to the 0.6 exceptions above. Group requests are coalesced and rate limited. Provider advertisements can outlive the DNS answers. Without an eligible answer the request ends in SERVFAIL.

### Try a new name across three hosts

Only enable contribution where publishing popular names from all clients is acceptable. On the first host run

```sh
SEEDNS_SHARING=popular docker compose up -d --build
for i in 1 2 3; do dig @127.0.0.1 -p 53053 www.cloudflare.com A +dnssec; done
sleep 6
docker compose exec seedns /seedns cache stats
```

Use a direct signed answer outside the current shared cache. Check for AD and an increase in `dynamic.promotions`. By default `min_hits: 3` counts requests for a name and type over a ten-minute window, including cache hits. One client can reach this threshold. Every two seconds the node processes a bounded batch of candidates. Only registrable public domains and their www hosts qualify. All links in a contributed alias chain must meet that rule. Recently popular dynamic sets can refresh with at most 30 seconds remaining. Only the emergency policy above permits stale answers.

On a second host with a fresh volume, run the following. A third node can bootstrap from either host. Peers need direct or relayed connectivity.

```sh
SEEDNS_DOH=off docker compose up -d --build
docker compose exec seedns /seedns doctor
dig @127.0.0.1 -p 53053 www.cloudflare.com A +dnssec
docker compose exec seedns /seedns cache stats
```

Check `imports`, `cache.dynamic.active` and `statistics.p2p` in /v1/status. Background bootstrap can populate the cache before a lookup, leaving the on-demand counter `cache.dynamic.hits` at zero. The verified/catalog ratio covers pinned records only. Use sharing in YAML or SEEDNS_SHARING in .env to persist a choice. Recreate without overrides to restore defaults.

**Privacy.** Discovery uses one of 32 groups. A contacted peer also sees a filter of public versions. Group, timing and IP can narrow the possible names. Contributed records contain full names and can be copied. Configure private suffixes in `exclude` before first use, e.g. `exclude: [corp.example.org, private.example.net]`. This suppresses dynamic P2P exchange. Use `forward` to prevent private names going to public DNS. Never put private data in catalog or trust.domains.

**Unsigned A/AAAA.** To originate observations dynamically, enable both `sharing: popular` and `trust.publish_unsigned: true`. To consume observations outside trust.domains, set `trust.dynamic: true`, pin independent publisher IDs in `trust.publishers` and choose `trust.threshold` of at least two. Only identical IP sets signed directly by distinct pinned peers count. Different CDN answers may prevent agreement. The fallback stays in memory, never sets AD and cannot be forwarded by the recipient. This grants broad authority over eligible names when the upstream is unavailable. It is disabled by default.


## Upgrade and diagnostics

From an existing checkout run `git pull --ff-only && docker compose up -d --build`. Keep the volume. Existing configurations enable community exchange on upgrade. Set SEEDNS_SHARING=off to retain the 0.2 static policy. No identity reset is needed. Group lookups require 0.3 or later. Keep the system clock synchronized.

```sh
docker compose exec seedns /seedns version
docker compose exec seedns /seedns doctor
docker compose exec seedns /seedns status
docker compose exec seedns /seedns peers
docker compose exec seedns /seedns network stats
docker compose exec seedns /seedns cache stats
```

With docker run, use `docker exec seedns /seedns doctor`. The doctor checks both listeners using intentionally refused queries and prints observed reachability, upstream health and snapshot progress. It does not test inbound connectivity from the Internet. `cache flush` explicitly clears both DNS caches and votes through the local data directory. Identity, peers and statistics survive. In-flight lookups and background refresh can refill the cache immediately.

The public network uses libp2p Kademlia discovery, QUIC/TCP, AutoNAT, optional relay volunteers and hole punching. No SeeDNS account is required. A pair behind restrictive NAT can remain disconnected without reachable peers or relay capacity. Enable `relay: true` only on a willing, reachable host with a suitable bandwidth budget. The node reannounces when its relay addresses change. Public peers can see identity, address and the public inventory. GossipSub carries refresh hints. No raw client query is sent to peers.

| Dashboard / GET /v1/status | Interpretation |
|---|---|
| routing / topicPeers | DHT routing peers / participants in the refresh topic |
| network.direct / relayed | Current best paths to known snapshot peers. The graph shows up to 12 immediate neighbors |
| lastSnapshot / imports | Last authenticated response, even an empty one / newer DNSSEC records accepted from peers since startup |
| firstSnapshotMs / firstImportMs | Time from startup, -1 while pending |
| verified / catalog | Fresh pinned sets / configured target count |
| online / degraded | Healthy upstream with / without a connected peer and a snapshot within 150 seconds |
| mesh-only / isolated | No healthy upstream, with / without recent connected mesh exchange |

A full catalog alone proves nothing about peer exchange. To test three homes, start two nodes normally. On a fresh third volume use `SEEDNS_DOH=off docker compose up -d --build`. Compare peer IDs and imports. Query an imported name with `dig @127.0.0.1 -p 53053 ietf.org A +dnssec`. Restore upstreams by recreating normally. A miss in this mode returns SERVFAIL. Keep existing volumes intact.

The dashboard stores query counts, hits, peer answers, latency sums and errors in aggregated time buckets for an hour, day, week and 30 days. History is saved every minute and on shutdown. Empty intervals also cover downtime. Counters start with the process. P95/P99 cover the last 4096 requests. RTT is a libp2p estimate where available. Prometheus metrics use aggregate labels without client IPs or names. Use SSH forwarding for remote access to the read-only panel.

## Configuration

Copy [seedns.example.yaml](seedns.example.yaml) to seedns.yaml and run `SEEDNS_CONFIG_FILE=./seedns.yaml docker compose up -d --force-recreate`. The default Compose mount uses the example. With docker run add `-v "$PWD/seedns.yaml:/config.yaml:ro" -e SEEDNS_CONFIG=/config.yaml`. The binary checks SEEDNS_CONFIG or an optional seedns.yaml. Environment settings take precedence. Supported overrides include SEEDNS_MODE, SEEDNS_PEERS, SEEDNS_DATA, SEEDNS_UI, SEEDNS_DNS, SEEDNS_DOH, SEEDNS_UPSTREAMS, SEEDNS_SHARING and SEEDNS_PROFILE.

- The default is Cloudflare DoH. Enable multiple HTTPS or TLS providers explicitly. Each receives periodic root NS probes and may receive queries. Fast healthy providers are preferred with sequential failover. SEEDNS_DOH overrides YAML upstreams. SEEDNS_UPSTREAMS takes a comma-separated list. Setting doh or SEEDNS_DOH to off disables public DNS upstreams including probes. Local forwarding and public P2P discovery remain independent.
- For a closed network use mode private on both ends. Start with empty peers, read the IDs and set SEEDNS_PEERS on each to the other node's multiaddr, e.g. /ip4/10.77.0.2/tcp/53054/p2p/PEER_ID. Recreate both. Use separate volumes for distinct networks. Disable upstreams separately for isolation.
- Additional lan listeners require a private address and explicit RFC1918/ULA client acl. No wildcard DNS binds. Configure forward zones with private or loopback IP:port. The longest suffix wins. Local UDP retries over TCP on truncation. Local failures never fall back to a public resolver. Configure all private zones including reverse zones. Public A/AAAA and SVCB/HTTPS address hints are filtered for private and other special destinations. Keep firewall rules in place.
- catalog and types define public RRsets. The former 16-name limit is replaced by a profile budget. The daemon checks exact positive chains including signed host names and CNAME links. Supported types are in the example. Private answers stay in memory. An offline alias needs the full chain and target in the shared cache. No general denial, wildcard or unsigned DNSSEC proof. The AD flag requires local validation and a client's DO or AD. Unsupported responses depend on upstream validation.
- Optional trust.domains lists explicitly public unsigned A/AAAA names. Publishers configure only these domains. Consumers list the same domains and pin distinct publisher peer IDs with an explicit threshold, preferably at least two. Arrange connectivity separately. Only matching directly signed observations count. The fallback is memory-only, capped at five minutes, never relayed and never sets AD. Each publisher is a trust decision. See [SECURITY.md](SECURITY.md).

| resources.profile | Go memory target | DB budget | SeeDNS peers | Snapshot up/down |
|---|---|---|---|---|
| lite | 128 MiB | 256 MiB | 16 | 1/5 Mbps |
| home (default) | 256 MiB | 2 GiB | 64 | 5/20 Mbps |
| full | 1 GiB | 20 GiB | 256 | 20/100 Mbps |
| infrastructure | 2 GiB | 40 GiB | 512 | 100/500 Mbps |

Override individual resource keys in YAML. Memory is a soft runtime target. Storage gates admission of new proofs. Compaction, statistics and metadata need additional space. Peer limits bound tracked neighbors, separate from DHT connections. Rates apply to catalog streams only. Use OS quotas for strict limits.

## Development

Use Go 1.26.6+ and `CGO_ENABLED=0 go build -o seedns .`. Run `go test ./...`, `go test -race ./...` and `go vet ./...`. The isolated suite includes three hosts, a relay with direct listeners shut, TLS, failover, malicious input and offline reuse. `go test -v -run TestPublicLookupOptIn -live` additionally contacts the configured single DoH endpoint. CI builds Linux amd64 and arm64. ARM hardware and real home NAT require field tests.
## Compatibility policy

Until 1.0.0, preview versions may introduce breaking changes when necessary. Check upgrade notes before updating, especially for peer protocols, configuration and stored data. The current 0.1 exchange support is specific to this preview.

Starting with 1.0.0, updates must remain backward compatible with stable versions. New functionality must preserve existing clients, peer interoperability and upgrades with existing data.
