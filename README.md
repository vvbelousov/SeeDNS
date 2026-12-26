# SeeDNS

**Seed + DNS. See + DNS.** Seed a cache with verifiable records and see what your node has learned.

[Русский](README.ru.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) · [CI](https://github.com/vvbelousov/SeeDNS/actions) · [Apache 2.0](LICENSE)

SeeDNS is an early Go implementation of a cooperative DNS cache. One executable, one container. It uses standard domain names. Start without an account, a list of trusted certificates or a hosted SeeDNS coordinator.

**0.2.0 preview** exchanges only explicitly configured public data. The default catalog requests ten A/AAAA sets from five zones. Local DNS can look up arbitrary names through encrypted upstreams. Coverage varies with signatures, TTLs and available peers. This is experimental software.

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

## Upgrade and diagnostics

From an existing checkout run `git pull --ff-only && docker compose up -d --build`. Keep the volume. A 0.1 peer still gets classic A/AAAA snapshots. Two 0.2 peers prefer signed incremental snapshots. Keep the system clock synchronized.

```sh
docker compose exec seedns /seedns version
docker compose exec seedns /seedns doctor
docker compose exec seedns /seedns status
docker compose exec seedns /seedns peers
docker compose exec seedns /seedns network stats
docker compose exec seedns /seedns cache stats
```

With docker run, use `docker exec seedns /seedns doctor`. The doctor checks both listeners using intentionally refused queries and prints observed reachability, upstream health and snapshot progress. It does not test inbound connectivity from the Internet. `cache flush` explicitly clears both DNS caches and votes through the local data directory. Identity, peers and statistics survive. In-flight lookups and background refresh can refill the cache immediately.

The public network uses libp2p Kademlia discovery, QUIC/TCP, AutoNAT, optional relay volunteers and hole punching. No SeeDNS account is required. A pair behind restrictive NAT can remain disconnected without reachable peers or relay capacity. Enable `relay: true` only on a willing, reachable host with a suitable bandwidth budget. The node reannounces when its relay addresses change. Public peers can see identity, address and the public inventory. GossipSub carries refresh hints. User lookups stay outside P2P.

| Dashboard / GET /v1/status | Interpretation |
|---|---|
| routing / topicPeers | DHT routing peers / participants in the refresh topic |
| network.direct / relayed | Current best paths to known snapshot peers. The graph shows up to 12 immediate neighbors |
| lastSnapshot / imports | Last authenticated response, even an empty one / newer DNSSEC records accepted from peers since startup |
| firstSnapshotMs / firstImportMs | Time from startup, -1 while pending |
| verified / catalog | Fresh signed sets from any source / configured target count |
| online / degraded | Healthy upstream with / without a connected peer and a snapshot within 150 seconds |
| mesh-only / isolated | No healthy upstream, with / without recent connected mesh exchange |

A full catalog alone proves nothing about peer exchange. To test three homes, start two nodes normally. On a fresh third volume use `SEEDNS_DOH=off docker compose up -d --build`. Compare peer IDs and imports. Query an imported name with `dig @127.0.0.1 -p 53053 ietf.org A +dnssec`. Restore upstreams by recreating normally. A miss in this mode returns SERVFAIL. Keep existing volumes intact.

The dashboard stores query counts, hits, peer answers, latency sums and errors in aggregated time buckets for an hour, day, week and 30 days. History is saved every minute and on shutdown. Empty intervals also cover downtime. Counters start with the process. P95/P99 cover the last 4096 requests. RTT is a libp2p estimate where available. Prometheus metrics use aggregate labels without client IPs or names. Use SSH forwarding for remote access to the read-only panel.

## Configuration

Copy [seedns.example.yaml](seedns.example.yaml) to seedns.yaml and run `SEEDNS_CONFIG_FILE=./seedns.yaml docker compose up -d --force-recreate`. The default Compose mount uses the example. With docker run add `-v "$PWD/seedns.yaml:/config.yaml:ro" -e SEEDNS_CONFIG=/config.yaml`. The binary checks SEEDNS_CONFIG or an optional seedns.yaml. Environment settings take precedence. Supported overrides include SEEDNS_MODE, SEEDNS_PEERS, SEEDNS_DATA, SEEDNS_UI, SEEDNS_DNS, SEEDNS_DOH, SEEDNS_UPSTREAMS and SEEDNS_PROFILE.

- The default is Cloudflare DoH. Enable multiple HTTPS or TLS providers explicitly. Each receives periodic root NS probes and may receive queries. Fast healthy providers are preferred with sequential failover. SEEDNS_DOH overrides YAML upstreams. SEEDNS_UPSTREAMS takes a comma-separated list. Setting doh or SEEDNS_DOH to off disables public DNS upstreams including probes. Local forwarding and public P2P discovery remain independent.
- For a closed network use mode private on both ends. Start with empty peers, read the IDs and set SEEDNS_PEERS on each to the other node's multiaddr, e.g. /ip4/10.77.0.2/tcp/53054/p2p/PEER_ID. Recreate both. Use separate volumes for distinct networks. Disable upstreams separately for isolation.
- Additional lan listeners require a private address and explicit RFC1918/ULA client acl. No wildcard DNS binds. Configure forward zones with private or loopback IP:port. The longest suffix wins. Local UDP retries over TCP on truncation. Local failures never fall back to a public resolver. Configure all private zones including reverse zones. Public A/AAAA and SVCB/HTTPS address hints are filtered for private and other special destinations. Keep firewall rules in place.
- catalog and types define public RRsets. The former 16-name limit is replaced by a profile budget. The daemon checks exact positive chains including signed host names and CNAME links. Supported types are in the example. On-demand names and key material stay in memory. An offline alias needs the full chain and target in the catalog. No general denial, wildcard or unsigned DNSSEC proof. The AD flag requires local validation and a client's DO or AD. Unsupported responses depend on upstream validation.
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
