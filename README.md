# SeeDNS

**Seed + DNS. See + DNS.** Seed a cache with verifiable records and see what your node has learned.

[Русский](README.ru.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) · [CI](https://github.com/vvbelousov/SeeDNS/actions) · [Apache 2.0](LICENSE)

SeeDNS is an early Go implementation of a cooperative DNS cache. One executable, one container. It uses standard domain names. Start without an account, a list of trusted certificates or a hosted SeeDNS coordinator.

**Preview limits:** only the configured catalog is exchanged. The default has ten A/AAAA RRsets from five signed zone apexes. Ordinary names outside it resolve locally via DoH and are never advertised. No promise of always-on peers, universal NAT traversal, offline resolution of arbitrary domains or production security.

## Run on Linux

With Docker Engine and Compose v2:

```sh
git clone https://github.com/vvbelousov/SeeDNS.git
cd SeeDNS
docker compose up -d --build
dig @127.0.0.1 -p 53053 cloudflare.com A +dnssec
dig @127.0.0.1 -p 53053 google.com A +tcp
curl -fsS http://127.0.0.1:53057/v1/status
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

## First start

1. Generate a persistent Ed25519 peer ID. Reopen Pebble and verify stored proofs against local root anchors.
2. Connect to the public libp2p Kademlia DHT using the library bootstrap list and rediscover the SeeDNS rendezvous. Retry previously successful peers. A DHT peer provides routing and need not be a SeeDNS participant.
3. Pull bounded catalog snapshots over authenticated streams. Verify the signed challenge and validate each DNSSEC chain independently. After a 12-second head start, fill missing or expiring catalog data from the configured DoH provider. Ordinary client requests never wait for this timer.
4. Send GossipSub refresh hints, not user questions. Poll periodically even in the absence of hints. Hosts behind NAT can use outbound connections. AutoRelay and hole punching depend on suitable reachable relay volunteers.

The dashboard distinguishes routing peers, SeeDNS topic peers, fresh verified records and **peer imports**. A full catalog can come entirely from DoH. A snapshot timestamp means a peer answered, not that any of its data passed validation. A new network with no active SeeDNS nodes has nothing to download from peers.

## Configuration

Run the binary from a writable directory with Go 1.26.6+ via `go run .` or build with `CGO_ENABLED=0 go build -o seedns .`. The binary reads an optional seedns.yaml in its working directory. See [seedns.example.yaml](seedns.example.yaml). SEEDNS_CONFIG selects another file. Environment overrides include SEEDNS_MODE, SEEDNS_PEERS (comma-separated multiaddrs), SEEDNS_DATA, SEEDNS_DNS, SEEDNS_UI and SEEDNS_DOH. Mount a custom file with `-v "$PWD/seedns.yaml:/config.yaml:ro" -e SEEDNS_CONFIG=/config.yaml` on docker run. The supplied Compose file passes mode, peers and DoH via environment.

- Public is the default. Use SEEDNS_DOH=off for peer-only operation. No negative or unsigned peer fallback exists. Set relay: true only on an intentionally public host with a suitable bandwidth budget. Relay service is off by default.
- In private mode the public DHT and relay discovery are disabled. Set mode and DoH independently. Start two hosts with SEEDNS_MODE=private and empty peers. Read each peer ID from /v1/status. Set SEEDNS_PEERS on each to the other host's full address, for example /ip4/10.77.0.2/tcp/53054/p2p/PEER_ID. Replace the IP and ID. Recreate both services and allow the P2P port between them. The allowlist is mutual. Use different volumes for unrelated networks.
- The catalog is public to connected peers. Configure at most 16 signed zone apex names, two to five labels, with DS delegations at each level. Only direct A and AAAA sets are portable. CNAMEs, wildcard expansions, unsigned names, denial proofs and arbitrary user history stay out of peer snapshots.
- Local DoH responses rely on the configured provider for validation. SeeDNS clears upstream AD. The AD bit is set only for locally verified positive sets when requested with AD or DO. There is no general recursive DNSSEC validator in this preview.

## Tests

```sh
go test ./...
go test -race ./...
go vet ./...
go test -v -run TestPublicLookupOptIn -live
```

The first commands use isolated fixtures. The final opt-in test fetches the configured public catalog from DoH, sends it to a second loopback peer and checks answers with its upstream disabled after disconnect. Linux amd64 and arm64 binaries are built by CI. ARM execution requires separate hardware testing.
