# SeeDNS design contract

One Go executable and a single container. The standard path must not require a separate validator process, a registration service, exchanging certificates or a pre-existing SeeDNS host owned by the maintainers.

1. Discovery uses public Kademlia rendezvous via libp2p. DHT bootstrap nodes provide routing, never DNS answers or trust. Private networks use a distinct DHT and an explicit peer allowlist.
2. Peers authenticate with persistent Ed25519 identities. Use libp2p QUIC or TCP, AutoNAT, hole punching and opt-in Circuit Relay v2. GossipSub carries only refresh hints. An authenticated peer can still lie.
3. No public recursion. Never broadcast user questions or expose private history. Bootstrap imports only configured public names. Every imported answer needs a locally verified chain to a built-in root trust anchor. No unsigned peer fallback, no vote count as proof. Bound CPU, storage and transfer sizes.
4. DNS clients use miekg/dns over UDP and TCP. Ordinary local cache misses use a configured validating DoH resolver. Keep imported proof data separate from private responses in Pebble.
5. The local read-only UI is embedded. Expose aggregate Prometheus counters, no per-domain labels. Keep DNS and admin ports on loopback by default. Configuration is optional YAML with environment overrides.
6. Gate changes on isolated tests including malicious input, offline reuse and actual libp2p streams. Never describe a simulation or a private test as an Internet deployment.
