# SeeDNS design contract

One Go executable and a single container. The standard path must not require a separate validator process, a registration service, exchanging certificates or a pre-existing SeeDNS host owned by the maintainers.

1. Discovery uses public Kademlia rendezvous via libp2p. DHT bootstrap nodes provide routing, never DNS answers or trust. Private networks use a distinct DHT and an explicit peer allowlist.
2. Peers authenticate with persistent Ed25519 identities. Use libp2p QUIC or TCP, AutoNAT, hole punching and opt-in Circuit Relay v2. GossipSub carries only refresh hints. An authenticated peer can still lie.
3. No public recursion. Never broadcast user questions or expose private history. Bootstrap can import eligible public sets outside the pinned catalog. Every public DNSSEC import needs a locally verified chain to a built-in root trust anchor. A separate opt-in fallback for unsigned addresses requires direct Ed25519 signatures from explicitly pinned publishers. Never infer authority from a count of arbitrary peers. Bound CPU, storage and transfer sizes.
4. DNS clients use miekg/dns over UDP and TCP. Eligible misses try P2P before the configured DoH or DoT pool. Private responses live in memory. Persist only public proofs, neighbor metadata and aggregate history in Pebble.
5. The local read-only UI is embedded. Expose aggregate Prometheus counters, no per-domain labels. Keep DNS and admin ports on loopback by default. Configuration is optional YAML with environment overrides.
6. Gate changes on isolated tests including malicious input, offline reuse and actual libp2p streams. Never describe a simulation or a private test as an Internet deployment.

## Background exchange

The preferred /seedns/snapshot/2.0.0 request carries a random 32-byte nonce followed by a 2048-byte Bloom filter of unexpired public catalog keys and their expiry versions. Four bit positions are derived from SHA-256. Every twelfth v2 pull sends an empty filter to recover from false positives. A 64-byte Ed25519 signature covers the negotiated protocol ID, entire request and response bytes. The JSON array has at most 32 entries, 512 KiB total and 96 KiB per proof. Selection rotates through available records and favors longer remaining lifetimes. Trust observations occupy at most 16 slots and are never forwarded. Legacy /seedns/snapshot/1.0.0 uses the nonce alone and only public signed address sets. Neither protocol requests user lookups.

The scheduler reacts to successful imports, near expiry, failed attempts and bounded GossipSub hints. Catalog popularity affects local refresh priority. Ordinary lookups, validation intermediates and signed publisher votes stay memory-only. Aggregate time series exclude names. A loopback GET API reports status. The only write command uses an ephemeral per-run control filename inside the private data directory.

## 0.3 dynamic exchange

- Public providers periodically announce groups containing fresh records under seedns.v3.pool.NN. To derive NN, lowercase the fully qualified owner, strip one leading www. and reduce the first SHA-256 byte modulo 32. The type stays out of the key so related sets can travel together. DHT entries are discovery hints only. Private mode contacts only authorized peers.
- A /seedns/bucket/3.0.0 stream requests one such group with a fresh 32-byte nonce, one group byte and the existing 2048-byte public inventory Bloom filter. The response follows the signed snapshot format above, including the complete request in signature verification. Check group membership, policy, canonical names, expiry and DNSSEC independently. No peer can trigger a recursive cache miss on a provider by supplying a domain.
- Misses share a group flight and a one-second cooldown. Local lookups use at most six new flights per second with burst twelve. DHT searches use one per two seconds with burst two. Foreground work has a 200 ms network budget with upstreams and 2.5 seconds otherwise. Partial responses and Bloom false positives can produce misses. Full snapshots still run in the background.
- Dynamic public proofs use a separate Pebble prefix and are revalidated on startup. Profile budgets allow one dynamic set per 256 KiB of memory target, clamped to 64–8192 entries. Pinned sets have separate admission. A bounded in-memory popularity window drives promotion and early refresh. Scheduled imports alone cannot trigger upstream refresh.
- The dashboard and Prometheus expose aggregate search, announcement, promotion and refresh counters. Group hits refer to on-demand lookups. Peer answers also include previously cached imports. The dynamic total excludes transient unsigned observations.
